import io
import json
import urllib.error
import pytest

from grok_diff_guardian.xai_client import GrokClientError, GrokConfig, request_grok_review


class _DummyResponse:
    def __init__(self, payload: dict):
        self._data = json.dumps(payload).encode("utf-8")

    def read(self) -> bytes:
        return self._data

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


def test_config_reads_xai_or_grok_env(monkeypatch):
    monkeypatch.delenv("XAI_API_KEY", raising=False)
    monkeypatch.delenv("GROK_API_KEY", raising=False)
    with pytest.raises(GrokClientError):
        GrokConfig.from_env()

    monkeypatch.setenv("GROK_API_KEY", "test-grok-key")
    cfg = GrokConfig.from_env(model="grok-4")
    assert cfg.api_key == "test-grok-key"
    assert cfg.model == "grok-4"


def test_request_grok_review_posts_expected_payload(monkeypatch):
    captured = {}

    def fake_urlopen(req, timeout=0):
        captured["url"] = req.full_url
        captured["auth"] = req.headers.get("Authorization")
        captured["body"] = json.loads(req.data.decode("utf-8"))
        return _DummyResponse({"choices": [{"message": {"content": "LGTM with minor notes."}}]})

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    cfg = GrokConfig(api_key="unit-test-key", model="grok-code-fast-1")
    out = request_grok_review(
        diff_text="+print('ok')",
        static_summary={"files_changed": 1, "severity_counts": {"high": 0, "medium": 0, "low": 0}, "files": []},
        config=cfg,
    )
    assert out == "LGTM with minor notes."
    assert captured["url"] == "https://api.x.ai/v1/chat/completions"
    assert captured["auth"] == "Bearer unit-test-key"
    assert captured["body"]["model"] == "grok-code-fast-1"


def test_request_grok_review_wraps_http_errors(monkeypatch):
    def fake_urlopen(_req, timeout=0):
        raise urllib.error.HTTPError(
            url="https://api.x.ai/v1/chat/completions",
            code=401,
            msg="Unauthorized",
            hdrs=None,
            fp=io.BytesIO(b'{"error":"invalid key"}'),
        )

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    cfg = GrokConfig(api_key="bad-key")
    with pytest.raises(GrokClientError, match="HTTP 401"):
        request_grok_review("+x=1", {"files_changed": 1, "files": []}, cfg)
