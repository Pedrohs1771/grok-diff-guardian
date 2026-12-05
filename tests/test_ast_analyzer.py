from grok_diff_guardian.ast_analyzer import (
    analyze_file_diffs,
    analyze_source,
    extract_python_symbols,
    find_enclosing_symbol,
)
from grok_diff_guardian.diff_parser import parse_unified_diff


SAMPLE_PY = """
class Worker:
    def process(self, payload):
        if payload:
            return eval(payload)
        try:
            return 1
        except:
            return 0
"""


def test_extract_python_symbols_and_enclosing_lookup():
    symbols = extract_python_symbols(SAMPLE_PY)
    names = [s.name for s in symbols]
    assert names == ["Worker", "Worker.process"]
    assert find_enclosing_symbol(symbols, 5) == "Worker.process"
    assert find_enclosing_symbol(symbols, 1) is None


def test_analyze_source_flags_ast_and_regex_risks_in_changed_lines():
    token_line = 'API_KEY = "xai-" + "secret"\n'
    fake_secret = "xai-" + "1234567890abcdef"
    source = SAMPLE_PY + f'SECRET = "{fake_secret}"\n' + token_line

    # Scope analysis to only the eval() line and SECRET line
    result = analyze_source("worker.py", source, changed_lines={5, 10})
    rule_ids = {f["rule_id"] for f in result["findings"]}
    assert "AST001" in rule_ids  # eval()
    assert "SEC001" in rule_ids  # hardcoded secret
    assert "AST006" not in rule_ids  # bare except on line 8 was outside changed_lines
    assert result["impacted_symbols"] == ["Worker.process"]


def test_analyze_file_diffs_handles_deleted_and_inline_diffs():
    diff = """diff --git a/old.py b/old.py
deleted file mode 100644
--- a/old.py
+++ /dev/null
@@ -1,1 +0,0 @@
-x = 1
diff --git a/api.py b/api.py
--- a/api.py
+++ b/api.py
@@ -1,0 +1,2 @@
+import requests
+requests.get("https://example.com", verify=False)
"""
    parsed = parse_unified_diff(diff)
    summary = analyze_file_diffs(parsed, repo_root=None)
    assert summary["files_changed"] == 2
    assert summary["severity_counts"]["high"] == 1
    assert summary["findings"][0]["rule_id"] == "SEC002"


def test_multilanguage_js_ts_and_rust_rules():
    ts_res = analyze_source(
        "src/view.tsx",
        "export function Card({ html }) { return <div dangerouslySetInnerHTML={{ __html: html }} />; }\n",
    )
    assert [f["rule_id"] for f in ts_res["findings"]] == ["JS001"]

    rs_res = analyze_source(
        "src/ffi.rs",
        "pub fn ptr_read(p: *const u8) -> u8 { unsafe { *p } }\n",
    )
    assert [f["rule_id"] for f in rs_res["findings"]] == ["RS001"]
    assert rs_res["findings"][0]["severity"] == "low"
