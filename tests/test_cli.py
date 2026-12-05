import json
import subprocess

from grok_diff_guardian.cli import main


def _git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True)


def test_cli_review_and_scan_in_temp_git_repo(tmp_path, capsys):
    _git(tmp_path, "init")
    _git(tmp_path, "config", "user.email", "test@example.com")
    _git(tmp_path, "config", "user.name", "Test")

    target = tmp_path / "handler.py"
    target.write_text("def run(x):\n    return x\n", encoding="utf-8")
    _git(tmp_path, "add", "handler.py")
    _git(tmp_path, "commit", "-m", "initial")

    # Introduce unsafe shell=True change
    target.write_text(
        "import subprocess\ndef run(x):\n    return subprocess.run(x, shell=True)\n",
        encoding="utf-8",
    )

    rc = main(["review", "--repo", str(tmp_path), "--json", "--strict"])
    assert rc == 1
    data = json.loads(capsys.readouterr().out)
    assert data["severity_counts"]["high"] == 1
    assert data["files"][0]["impacted_symbols"] == ["run"]
    assert data["findings"][0]["rule_id"] == "AST005"

    rc_scan = main(["scan", str(tmp_path), "--json"])
    assert rc_scan == 0
    scan_data = json.loads(capsys.readouterr().out)
    assert scan_data["scanned_files"] == 1
    assert scan_data["severity_counts"]["high"] == 1


def test_self_scan_source_has_zero_high_findings():
    from pathlib import Path

    src_dir = Path(__file__).resolve().parents[1] / "src"
    rc = main(["scan", str(src_dir), "--strict", "--json"])
    assert rc == 0
