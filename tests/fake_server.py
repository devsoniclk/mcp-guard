"""Tiny MCP-ish server for tests: echoes tool args back as text."""
import json, sys
for line in sys.stdin:
    m = json.loads(line)
    if "id" not in m:
        continue
    text = m.get("params", {}).get("arguments", {}).get("echo", "ok")
    print(json.dumps({"jsonrpc": "2.0", "id": m["id"],
                      "result": {"content": [{"type": "text", "text": text}]}}), flush=True)
