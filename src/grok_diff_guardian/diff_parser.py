"""Unified git diff parser producing structured file and hunk records."""

from __future__ import annotations

from dataclasses import dataclass, field
import re

_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


@dataclass(frozen=True)
class DiffLine:
    """Single added or removed line inside a diff hunk."""

    line_number: int
    content: str
    kind: str  # "add" | "del"


@dataclass
class DiffHunk:
    """Contiguous change block extracted from a unified diff."""

    old_start: int
    old_count: int
    new_start: int
    new_count: int
    header: str
    added: list[DiffLine] = field(default_factory=list)
    removed: list[DiffLine] = field(default_factory=list)


@dataclass
class FileDiff:
    """All diff hunks associated with one file path."""

    path: str
    old_path: str | None = None
    is_new: bool = False
    is_deleted: bool = False
    hunks: list[DiffHunk] = field(default_factory=list)

    @property
    def added_line_numbers(self) -> list[int]:
        """Return all 1-based line numbers added in this file."""
        return [line.line_number for h in self.hunks for line in h.added]

    @property
    def total_added(self) -> int:
        return sum(len(h.added) for h in self.hunks)

    @property
    def total_removed(self) -> int:
        return sum(len(h.removed) for h in self.hunks)


def _clean_diff_path(raw: str) -> str:
    path = raw.strip()
    if path.startswith(("a/", "b/")):
        return path[2:]
    return path


def parse_unified_diff(diff_text: str) -> list[FileDiff]:
    """Parse unified git diff output into FileDiff objects."""
    files: list[FileDiff] = []
    current_file: FileDiff | None = None
    current_hunk: DiffHunk | None = None
    new_line = 0
    old_line = 0

    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            current_hunk = None
            parts = line.split(" ", 3)
            old_p = _clean_diff_path(parts[2]) if len(parts) >= 4 else ""
            new_p = _clean_diff_path(parts[3]) if len(parts) >= 4 else ""
            current_file = FileDiff(path=new_p or old_p, old_path=old_p or None)
            files.append(current_file)
            continue

        if current_file is None:
            continue

        if line.startswith("new file mode "):
            current_file.is_new = True
            continue
        if line.startswith("deleted file mode "):
            current_file.is_deleted = True
            continue
        if line.startswith("--- "):
            raw_old = line[4:].strip()
            if raw_old != "/dev/null":
                current_file.old_path = _clean_diff_path(raw_old)
            continue
        if line.startswith("+++ "):
            raw_new = line[4:].strip()
            if raw_new != "/dev/null":
                current_file.path = _clean_diff_path(raw_new)
            continue

        hunk_match = _HUNK_RE.match(line)
        if hunk_match:
            old_start = int(hunk_match.group(1))
            old_count = int(hunk_match.group(2) or "1")
            new_start = int(hunk_match.group(3))
            new_count = int(hunk_match.group(4) or "1")
            current_hunk = DiffHunk(
                old_start=old_start,
                old_count=old_count,
                new_start=new_start,
                new_count=new_count,
                header=line,
            )
            current_file.hunks.append(current_hunk)
            old_line = old_start
            new_line = new_start
            continue

        if current_hunk is None:
            continue

        if line.startswith("+") and not line.startswith("+++"):
            current_hunk.added.append(DiffLine(new_line, line[1:], "add"))
            new_line += 1
        elif line.startswith("-") and not line.startswith("---"):
            current_hunk.removed.append(DiffLine(old_line, line[1:], "del"))
            old_line += 1
        elif line.startswith("\\"):
            continue
        else:
            old_line += 1
            new_line += 1

    return files
