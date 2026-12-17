"""Run with OPENCODE=/path/to/opencode python3 test/opencode-smoke.py."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

binary = os.environ.get("OPENCODE", "opencode")
plugin = Path(__file__).resolve().parents[1]
requests = []
prompt_secret = "demo-egg-123"
file_secret = "demo-pony-456"


class Provider(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        raw = self.rfile.read(int(self.headers["Content-Length"]))
        payload = json.loads(raw)
        requests.append((payload, self.headers.get("Authorization")))
        tools = [m for m in payload["messages"] if m["role"] == "tool"]
        call = None
        if payload.get("tools"):
            if not tools:
                call = ("read", {"path": "fixture.txt"})
            elif len(tools) == 1:
                call = ("write", {"path": "fixture.txt", "content": "API_KEY=[REDACTED]"})
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        delta = {"role": "assistant", "content": "done"}
        if call:
            name, args = call
            delta = {"role": "assistant", "tool_calls": [{"index": 0, "id": "call_" + name,
                     "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}]}
        for d, stop in [(delta, None), ({}, "tool_calls" if call else "stop")]:
            chunk = {"id": "chatcmpl-probe", "object": "chat.completion.chunk", "model": "test",
                     "choices": [{"index": 0, "delta": d, "finish_reason": stop}]}
            self.wfile.write(("data: " + json.dumps(chunk) + "\n\n").encode())
        self.wfile.write(b"data: [DONE]\n\n")


with tempfile.TemporaryDirectory() as tmp, ThreadingHTTPServer(("127.0.0.1", 0), Provider) as server:
    threading.Thread(target=server.serve_forever, daemon=True).start()
    root = Path(tmp)
    env = os.environ.copy()
    env["PWD"] = str(root)
    for key in ["CONFIG", "DATA", "STATE", "CACHE"]:
        env["XDG_" + key + "_HOME"] = str(root / key.lower())
    config = {"plugins": [str(plugin)], "model": "probe/test", "providers": {"probe": {
        "package": "@opencode/ai/providers/openai-compatible",
        "settings": {"baseURL": f"http://127.0.0.1:{server.server_port}/v1", "apiKey": "local-only"},
        "models": {"test": {}}}}}
    (root / "opencode.json").write_text(json.dumps(config))
    fixture = root / "fixture.txt"
    fixture.write_text("API_KEY=" + file_secret)

    def run(*args):
        result = subprocess.run([binary, *args, "--standalone"], cwd=root, env=env, capture_output=True,
                              text=True, timeout=50)
        assert result.returncode == 0, result.stderr + result.stdout
        return result.stdout

    output = run("run", "-m", "probe/test", "--format", "json", "password=" + prompt_secret)
    records = [json.loads(line) for line in output.splitlines() if line.startswith("{")]
    assert records and all(r["type"] != "error" for r in records), output
    local = run("session", "export", records[0]["sessionID"])
    assert file_secret not in local and prompt_secret not in local
    assert "[REDACTED]" in local
    assert fixture.read_text() == "API_KEY=" + file_secret
    assert len(requests) >= 4
    bodies = [json.dumps(payload) for payload, _ in requests]
    assert all(prompt_secret not in b and file_secret not in b for b in bodies)
    assert any("API_KEY=[REDACTED]" in b and "narrower edit" in b for b in bodies)
    assert all(auth == "Bearer local-only" for _, auth in requests)
    print(f"PASS: {len(requests)} provider requests, redacted session export, rejected file write.")
    server.shutdown()
