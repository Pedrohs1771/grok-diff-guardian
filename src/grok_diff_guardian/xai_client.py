"""Zero-dependency HTTP client for xAI's Grok Chat Completions API."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
import urllib.error
import urllib.request

DEFAULT_BASE_URL = "https://api.x.ai/v1"
DEFAULT_MODEL = "grok-code-fast-1"


class GrokClientError(RuntimeError):
    """Raised when the xAI API request cannot be completed or parsed."""


@dataclass(frozen=True)
class GrokConfig:
    """Configuration for xAI Grok API calls."""

    api_key: str
    model: str = DEFAULT_MODEL
    base_url: str = DEFAULT_BASE_URL
    timeout_sec: float = 45.0

    @classmethod
    def from_env(cls, model: str | None = None) -> "GrokConfig":
        """Build configuration from XAI_API_KEY or GROK_API_KEY."""
        api_key = os.environ.get("XAI_API_KEY") or os.environ.get("GROK_API_KEY") or ""
        if not api_key:
            raise GrokClientError("Missing XAI_API_KEY or GROK_API_KEY environment variable.")
        return cls(
            api_key=api_key,
            model=model or os.environ.get("GROK_MODEL") or DEFAULT_MODEL,
            base_url=(os.environ.get("XAI_BASE_URL") or DEFAULT_BASE_URL).rstrip("/"),
        )


def build_review_prompt(diff_text: str, static_summary: dict, max_diff_chars: int = 12000) -> str:
    """Assemble an AST-enriched code review prompt for Grok."""
    summary_json = json.dumps(
        {
            "files_changed": static_summary.get("files_changed", 0),
            "severity_counts": static_summary.get("severity_counts", {}),
            "files": [
                {
                    "path": f.get("path"),
                    "impacted_symbols": f.get("impacted_symbols", []),
                    "findings": f.get("findings", []),
                }
                for f in static_summary.get("files", [])
            ],
        },
        indent=2,
    )
    trimmed_diff = diff_text[:max_diff_chars]
    if len(diff_text) > max_diff_chars:
        trimmed_diff += "\n... [diff truncated]"

    return (
        "You are a senior security and systems code reviewer.\n"
        "Use the AST impact summary and static findings below together with the unified diff.\n"
        "Return concise, actionable findings grouped by severity (High/Medium/Low), "
        "calling out regressions, edge cases, and concrete fixes.\n\n"
        f"AST & Static Analysis Summary:\n```json\n{summary_json}\n```\n\n"
        f"Unified Diff:\n```diff\n{trimmed_diff}\n```"
    )


def request_grok_review(
    diff_text: str,
    static_summary: dict,
    config: GrokConfig,
) -> str:
    """Send an AST-enriched diff review request to xAI's Grok API."""
    prompt = build_review_prompt(diff_text, static_summary)
    payload = {
        "model": config.model,
        "temperature": 0.1,
        "messages": [
            {
                "role": "system",
                "content": "You review git diffs with precision. Never invent lines or symbols absent from the input.",
            },
            {"role": "user", "content": prompt},
        ],
    }

    req = urllib.request.Request(
        url=f"{config.base_url}/chat/completions",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {config.api_key}",
            "Content-Type": "application/json",
            "User-Agent": "grok-diff-guardian/0.1.0",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=config.timeout_sec) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")[:300]
        raise GrokClientError(f"xAI API HTTP {exc.code}: {err_body}") from exc
    except urllib.error.URLError as exc:
        raise GrokClientError(f"xAI API network error: {exc.reason}") from exc
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise GrokClientError(f"Malformed xAI API response: {exc}") from exc

    try:
        return str(body["choices"][0]["message"]["content"]).strip()
    except (KeyError, IndexError, TypeError) as exc:
        raise GrokClientError(f"Unexpected xAI response structure: {body}") from exc
