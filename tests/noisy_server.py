"""A server that writes a banner to stdout before answering, which the stdio
binding does not allow."""
import json
import sys

print("starting fake server v1.2 (this is not JSON)")
for line in sys.stdin:
    message = json.loads(line)
    if "id" not in message:
        continue
    print(json.dumps({"jsonrpc": "2.0", "id": message["id"],
                      "result": {"content": [{"type": "text", "text": "ok"}]}}), flush=True)
