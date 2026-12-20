# Zed

Zed calls them context servers. They live under `context_servers` in
`settings.json`.

```json
{
  "context_servers": {
    "guarded-fs": {
      "command": "mcp-guard",
      "args": ["--policy", "/abs/path/policy.json", "--",
               "npx", "-y", "@modelcontextprotocol/server-filesystem", "/home/me/work"],
      "env": {}
    }
  }
}
```

Zed only starts context servers that are enabled for the project
(`enable_all_context_servers`, or per server), so if the tools do not appear,
check that first.

Source: https://zed.dev/docs/ai/mcp (read 21 Dec 2026).
