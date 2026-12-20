# Cursor

Cursor reads `mcpServers` from its `mcp.json`, the same shape most clients use.

```json
{
  "mcpServers": {
    "guarded-fs": {
      "command": "mcp-guard",
      "args": ["--policy", "/abs/path/policy.json", "--",
               "npx", "-y", "@modelcontextprotocol/server-filesystem", "/home/me/work"]
    }
  }
}
```

A stdio entry is a `command` plus `args`, with an optional `env` object. Nothing
else is needed.

Source: https://cursor.com/docs/context/mcp (read 21 Dec 2026).
