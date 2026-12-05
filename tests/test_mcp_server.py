import io
import json

from grok_diff_guardian.mcp_server import MCPServer, serve_stdio


def test_mcp_initialize_and_tools_list(tmp_path):
    server = MCPServer(default_repo=tmp_path)

    init_resp = server.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    assert init_resp["result"]["serverInfo"]["name"] == "grok-diff-guardian"

    list_resp = server.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    tool_names = [t["name"] for t in list_resp["result"]["tools"]]
    assert tool_names == ["analyze_diff", "inspect_ast_file", "scan_repo_risks"]


def test_mcp_inspect_ast_and_stdio_loop(tmp_path):
    sample = tmp_path / "mod.py"
    sample.write_text("def greet(name):\n    return f'hi {name}'\n", encoding="utf-8")

    requests = "\n".join(
        [
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}),
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "inspect_ast_file", "arguments": {"path": "mod.py"}},
                }
            ),
        ]
    ) + "\n"

    stdout = io.StringIO()
    serve_stdio(default_repo=tmp_path, stdin=io.StringIO(requests), stdout=stdout)
    responses = [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]
    assert len(responses) == 2  # notification produces no response
    tool_payload = json.loads(responses[1]["result"]["content"][0]["text"])
    assert tool_payload["symbols"][0]["name"] == "greet"
    assert tool_payload["symbols"][0]["args"] == ["name"]
