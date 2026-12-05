"""AST symbol mapping and deterministic security/reliability static checks."""

from __future__ import annotations

import ast
from dataclasses import asdict, dataclass, field
from pathlib import Path
import re

from .diff_parser import FileDiff

_BRANCH_NODES = (
    ast.If,
    ast.For,
    ast.AsyncFor,
    ast.While,
    ast.With,
    ast.AsyncWith,
    ast.Try,
    ast.IfExp,
    ast.Match,
)


@dataclass(frozen=True)
class SymbolSpan:
    """AST function or class span within a Python source file."""

    name: str
    kind: str  # "class" | "function" | "async_function"
    start_line: int
    end_line: int
    complexity: int
    args: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class Finding:
    """Deterministic security or code-quality finding."""

    rule_id: str
    severity: str  # "high" | "medium" | "low"
    path: str
    line: int
    message: str
    symbol: str | None = None
    snippet: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class LineRule:
    """Regex-backed line inspection rule."""

    rule_id: str
    severity: str
    pattern: re.Pattern[str]
    message: str
    extensions: tuple[str, ...] = ()


_LINE_RULES: tuple[LineRule, ...] = (
    LineRule(
        rule_id="SEC001",
        severity="high",
        pattern=re.compile(r"\b(?:xai|sk|ghp|gho|AKIA)[-_A-Za-z0-9]{12,}"),
        message="Potential hardcoded API key or access token detected.",
    ),
    LineRule(
        rule_id="SEC002",
        severity="high",
        pattern=re.compile(r"verify\s*=\s*False\b"),
        message="TLS certificate verification disabled via verify flag.",
    ),
    LineRule(
        rule_id="SEC003",
        severity="high",
        pattern=re.compile(r"yaml\.load\s*\((?![^)]*Loader\s*=)"),
        message="Unsafe YAML load call without explicit SafeLoader.",
        extensions=(".py",),
    ),
    LineRule(
        rule_id="SEC004",
        severity="medium",
        pattern=re.compile(r"f[\"'](?:SELECT|INSERT|UPDATE|DELETE)\b[^\"']*\{", re.IGNORECASE),
        message="Potential SQL injection via f-string interpolation.",
        extensions=(".py",),
    ),
    LineRule(
        rule_id="JS001",
        severity="high",
        pattern=re.compile(r"\b(?:dangerouslySetInnerHTML|\.innerHTML\s*=)"),
        message="Direct DOM HTML sink detected; ensure input is sanitized.",
        extensions=(".js", ".jsx", ".ts", ".tsx"),
    ),
    LineRule(
        rule_id="JS002",
        severity="high",
        pattern=re.compile(r"\bchild_process\b.*\bexec(?:Sync)?\s*\("),
        message="Shell command execution via child_process; prefer execFile with an argument array.",
        extensions=(".js", ".ts", ".mjs", ".cjs"),
    ),
    LineRule(
        rule_id="RS001",
        severity="low",
        pattern=re.compile(r"\bunsafe\s*\{"),
        message="Rust unsafe block introduced; verify memory and aliasing invariants.",
        extensions=(".rs",),
    ),
)

_PY_CALL_SINKS: dict[str, tuple[str, str, str]] = {
    "eval": ("AST001", "high", "Dynamic code execution via eval()."),
    "exec": ("AST002", "high", "Dynamic code execution via exec()."),
    "os.system": ("AST003", "high", "OS shell invocation via os.system(); prefer subprocess list args."),
    "pickle.loads": ("AST004", "high", "Untrusted deserialization risk via pickle.loads()."),
    "pickle.load": ("AST004", "high", "Untrusted deserialization risk via pickle.load()."),
}


def _node_complexity(node: ast.AST) -> int:
    branches = sum(1 for child in ast.walk(node) if isinstance(child, _BRANCH_NODES))
    return 1 + branches


def extract_python_symbols(source: str) -> list[SymbolSpan]:
    """Parse Python source into top-level and nested class/function spans."""
    tree = ast.parse(source)
    symbols: list[SymbolSpan] = []

    def visit(node: ast.AST, prefix: str = "") -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.ClassDef):
                qual = f"{prefix}{child.name}"
                symbols.append(
                    SymbolSpan(
                        name=qual,
                        kind="class",
                        start_line=child.lineno,
                        end_line=child.end_lineno or child.lineno,
                        complexity=_node_complexity(child),
                    )
                )
                visit(child, prefix=f"{qual}.")
            elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qual = f"{prefix}{child.name}"
                kind = "async_function" if isinstance(child, ast.AsyncFunctionDef) else "function"
                args = [a.arg for a in child.args.args]
                symbols.append(
                    SymbolSpan(
                        name=qual,
                        kind=kind,
                        start_line=child.lineno,
                        end_line=child.end_lineno or child.lineno,
                        complexity=_node_complexity(child),
                        args=args,
                    )
                )
                visit(child, prefix=f"{qual}.")

    visit(tree)
    return symbols


def find_enclosing_symbol(symbols: list[SymbolSpan], line_number: int) -> str | None:
    """Return the innermost symbol enclosing a 1-based line number."""
    matches = [s for s in symbols if s.start_line <= line_number <= s.end_line]
    if not matches:
        return None
    innermost = min(matches, key=lambda s: (s.end_line - s.start_line, -s.start_line))
    return innermost.name


def _call_name(node: ast.Call) -> str:
    func = node.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
        return f"{func.value.id}.{func.attr}"
    return ""


def _scan_python_ast(
    path: str,
    source: str,
    symbols: list[SymbolSpan],
    allowed_lines: set[int] | None,
) -> list[Finding]:
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        return [
            Finding(
                rule_id="AST000",
                severity="high",
                path=path,
                line=exc.lineno or 1,
                message=f"Python syntax error: {exc.msg}",
            )
        ]

    lines = source.splitlines()
    findings: list[Finding] = []

    def in_scope(lineno: int) -> bool:
        return allowed_lines is None or lineno in allowed_lines

    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and in_scope(node.lineno):
            name = _call_name(node)
            if name in _PY_CALL_SINKS:
                rule_id, severity, msg = _PY_CALL_SINKS[name]
                snippet = lines[node.lineno - 1].strip() if 0 < node.lineno <= len(lines) else ""
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        severity=severity,
                        path=path,
                        line=node.lineno,
                        message=msg,
                        symbol=find_enclosing_symbol(symbols, node.lineno),
                        snippet=snippet,
                    )
                )
            elif name.startswith("subprocess.") and any(
                kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in node.keywords
            ):
                snippet = lines[node.lineno - 1].strip() if 0 < node.lineno <= len(lines) else ""
                findings.append(
                    Finding(
                        rule_id="AST005",
                        severity="high",
                        path=path,
                        line=node.lineno,
                        message="Subprocess invoked with shell=True; pass an argument list instead.",
                        symbol=find_enclosing_symbol(symbols, node.lineno),
                        snippet=snippet,
                    )
                )
        elif isinstance(node, ast.ExceptHandler) and node.type is None and in_scope(node.lineno):
            snippet = lines[node.lineno - 1].strip() if 0 < node.lineno <= len(lines) else ""
            findings.append(
                Finding(
                    rule_id="AST006",
                    severity="low",
                    path=path,
                    line=node.lineno,
                    message="Bare except: catches BaseException/KeyboardInterrupt; catch Exception or specific types.",
                    symbol=find_enclosing_symbol(symbols, node.lineno),
                    snippet=snippet,
                )
            )

    return findings


def scan_text_lines(
    path: str,
    text: str,
    symbols: list[SymbolSpan] | None = None,
    allowed_lines: set[int] | None = None,
) -> list[Finding]:
    """Run line-level security/secret regex rules against source text."""
    findings: list[Finding] = []
    sym_list = symbols or []
    suffix = Path(path).suffix.lower()
    active_rules = [r for r in _LINE_RULES if not r.extensions or suffix in r.extensions]
    for idx, line in enumerate(text.splitlines(), start=1):
        if allowed_lines is not None and idx not in allowed_lines:
            continue
        stripped = line.strip()
        if stripped.startswith(("#", "//")):
            continue
        for rule in active_rules:
            if rule.pattern.search(line):
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        severity=rule.severity,
                        path=path,
                        line=idx,
                        message=rule.message,
                        symbol=find_enclosing_symbol(sym_list, idx) if sym_list else None,
                        snippet=stripped[:160],
                    )
                )
    return findings


def analyze_source(path: str, source: str, changed_lines: set[int] | None = None) -> dict:
    """Analyze a single source string with AST (if Python) and static rules."""
    is_python = path.endswith(".py")
    symbols: list[SymbolSpan] = []
    findings: list[Finding] = []

    if is_python:
        try:
            symbols = extract_python_symbols(source)
        except SyntaxError:
            symbols = []
        findings.extend(_scan_python_ast(path, source, symbols, changed_lines))

    findings.extend(scan_text_lines(path, source, symbols, changed_lines))
    impacted_symbols = sorted(
        {
            sym
            for ln in (changed_lines or set())
            if (sym := find_enclosing_symbol(symbols, ln)) is not None
        }
    )

    return {
        "path": path,
        "symbols": [asdict(s) for s in symbols],
        "impacted_symbols": impacted_symbols,
        "findings": [f.to_dict() for f in findings],
    }


def analyze_file_diffs(file_diffs: list[FileDiff], repo_root: Path | None = None) -> dict:
    """Analyze parsed diffs against repository files on disk when available."""
    results: list[dict] = []
    all_findings: list[dict] = []

    for fdiff in file_diffs:
        if fdiff.is_deleted:
            results.append(
                {
                    "path": fdiff.path,
                    "deleted": True,
                    "added_lines": 0,
                    "removed_lines": fdiff.total_removed,
                    "impacted_symbols": [],
                    "findings": [],
                }
            )
            continue

        changed = set(fdiff.added_line_numbers)
        disk_text: str | None = None
        if repo_root is not None:
            candidate = repo_root / fdiff.path
            if candidate.is_file():
                disk_text = candidate.read_text(encoding="utf-8", errors="replace")

        if disk_text is not None:
            analysis = analyze_source(fdiff.path, disk_text, changed_lines=changed)
            impacted = analysis["impacted_symbols"]
            file_findings = analysis["findings"]
        else:
            added_lines_map = {
                dl.line_number: dl.content for hunk in fdiff.hunks for dl in hunk.added
            }
            pseudo_text = "\n".join(
                added_lines_map.get(i, "") for i in range(1, max(added_lines_map, default=0) + 1)
            )
            file_findings = [
                f.to_dict()
                for f in scan_text_lines(fdiff.path, pseudo_text, allowed_lines=set(added_lines_map))
            ]
            impacted = []

        all_findings.extend(file_findings)
        results.append(
            {
                "path": fdiff.path,
                "deleted": False,
                "added_lines": fdiff.total_added,
                "removed_lines": fdiff.total_removed,
                "impacted_symbols": impacted,
                "findings": file_findings,
            }
        )

    severity_counts = {"high": 0, "medium": 0, "low": 0}
    for item in all_findings:
        sev = item.get("severity", "low")
        if sev in severity_counts:
            severity_counts[sev] += 1

    return {
        "files_changed": len(file_diffs),
        "severity_counts": severity_counts,
        "files": results,
        "findings": all_findings,
    }


def scan_directory(target: Path, extensions: tuple[str, ...] = (".py", ".js", ".ts", ".rs")) -> dict:
    """Scan a file or directory recursively for deterministic findings."""
    paths = [target] if target.is_file() else sorted(
        p for p in target.rglob("*")
        if p.is_file()
        and p.suffix in extensions
        and ".git" not in p.parts
        and ".venv" not in p.parts
        and "node_modules" not in p.parts
        and "__pycache__" not in p.parts
    )
    findings: list[dict] = []
    scanned = 0
    for path in paths:
        scanned += 1
        text = path.read_text(encoding="utf-8", errors="replace")
        rel = str(path.relative_to(target)) if target.is_dir() else path.name
        analysis = analyze_source(rel, text, changed_lines=None)
        findings.extend(analysis["findings"])

    severity_counts = {"high": 0, "medium": 0, "low": 0}
    for item in findings:
        sev = item.get("severity", "low")
        if sev in severity_counts:
            severity_counts[sev] += 1

    return {
        "scanned_files": scanned,
        "severity_counts": severity_counts,
        "findings": findings,
    }
